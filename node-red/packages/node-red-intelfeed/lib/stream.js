/**
 * The resumable stream consumer behind the intelfeed in and webhook in nodes.
 * Connects to GET /api/events/stream, parses SSE, keeps the cursor via the
 * caller's load/save hooks (the node uses the file context store), and
 * reconnects with backoff.
 *
 * The cursor follows the stream, not only the events this node asked for:
 * the server sends stream.position with its current event id whenever the
 * stream is idle, and that id is saved. A node that listens for a rare
 * event type therefore resumes from where the stream was when it stopped,
 * and receives what happened while it was down. A node with no cursor yet
 * (its first start) receives events from now on.
 *
 * catchUpMinutes caps how far back a reconnect replays. Events that
 * occurred earlier than that before the connection opened are skipped and
 * counted through onSkipped. null means no cap.
 *
 * stream.reset says the saved cursor does not fit what the server holds
 * (older than anything retained, or ahead of the newest event after a
 * database restore). The connection stays open: the server goes on with
 * what it has, and the catch-up cap decides how much of it is handled.
 *
 * An event whose handler throws is reported through onError and skipped:
 * the cursor moves past it, so one bad event cannot be replayed forever.
 * The exception is a failure that is the API being away (no answer, a
 * timeout, a 5xx, a 429): the connection is dropped with the cursor where
 * it was, and the event is handled again after the reconnect. The same
 * event is retried RETRY_LIMIT times before it is skipped like any other.
 *
 * Delivery is at least once. The server sends some events with no SSE id
 * (while a slow transaction's events are still to come, see
 * StreamHorizon in the API), so the cursor stays below them and a
 * reconnect replays them. The ids handled that way are remembered, and a
 * repeat is dropped. The cursor never moves backwards except on
 * stream.reset.
 */

"use strict";

const INITIAL_BACKOFF_MS = 1000;
const MAX_BACKOFF_MS = 60 * 1000;
// The server pings every 30s. A connection that goes this long with no
// bytes at all is dead without a FIN (an api restart behind a proxy), and
// is aborted so run() reconnects instead of reading forever.
const IDLE_MS = 90 * 1000;
// How many times one event is handled again after the API failed under it.
const RETRY_LIMIT = 5;
// An event this recent means the stream has caught up with the present.
const LIVE_MS = 60 * 1000;

// True for a failure that says the API is away, not that the event is bad.
function isTransient(err) {
    if (!err) return false;
    if (err.statusCode !== undefined) return err.statusCode >= 500 || err.statusCode === 429;
    return err.name === "TimeoutError" || err.name === "AbortError" || err.name === "TypeError" || Boolean(err.cause);
}

class RetryEvent extends Error {}

// An event's occurred_at as epoch ms. The API writes UTC; a value with no
// offset is read as UTC, not as this process's local time.
function occurredAtMs(data) {
    const text = data && typeof data === "object" ? data.occurred_at : null;
    if (typeof text !== "string" || !text) return null;
    const ms = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(text) ? text : text + "Z");
    return Number.isNaN(ms) ? null : ms;
}

class StreamConsumer {
    constructor({ client, types, loadCursor, saveCursor, onEvent, onStatus, onReset, onError, onSkipped, catchUpMinutes = null }) {
        this.client = client;
        this.types = types || [];
        this.loadCursor = loadCursor;
        this.saveCursor = saveCursor;
        this.onEvent = onEvent;
        this.onStatus = onStatus || (() => {});
        this.onReset = onReset || (() => {});
        this.onError = onError || (() => {});
        this.onSkipped = onSkipped || (() => {});
        this.catchUpMs =
            catchUpMinutes === null || catchUpMinutes === undefined ? null : Math.max(0, Number(catchUpMinutes)) * 60000;
        this.cutoffMs = null;
        // When the current outage began: the catch-up window is measured
        // from here, however many reconnects the replay takes.
        this.outageAt = null;
        this.skipped = 0;
        // Event ids handled from frames that carried no cursor id.
        this.handled = new Set();
        this.cursor = null;
        this.retries = { id: null, count: 0 };
        this.running = null;
        this.stopped = false;
        this.backoffMs = INITIAL_BACKOFF_MS;
        this.abort = null;
        this.wakeBackoff = null;
    }

    /** Stop, and resolve once the event being handled (if any) has finished. */
    stop() {
        this.stopped = true;
        if (this.abort) this.abort.abort();
        if (this.wakeBackoff) this.wakeBackoff();
        return this.running || Promise.resolve();
    }

    run() {
        this.running = this._run();
        return this.running;
    }

    async _run() {
        while (!this.stopped) {
            try {
                await this._connectOnce();
            } catch (err) {
                if (this.stopped) return;
                this.onStatus("disconnected: " + String(err.message || err).slice(0, 60));
                // stop() ends the wait early, and the timer does not keep
                // the process alive.
                await new Promise((resolve) => {
                    const timer = setTimeout(resolve, this.backoffMs);
                    if (timer.unref) timer.unref();
                    this.wakeBackoff = () => {
                        clearTimeout(timer);
                        resolve();
                    };
                });
                this.wakeBackoff = null;
                this.backoffMs = Math.min(this.backoffMs * 2, MAX_BACKOFF_MS);
            }
        }
    }

    async _connectOnce() {
        const cursor = await this.loadCursor();
        const cursorNumber = Number(cursor);
        this.cursor = cursor === null || cursor === undefined || cursor === "" || !Number.isFinite(cursorNumber) ? null : cursorNumber;
        const params = new URLSearchParams();
        if (cursor !== null && cursor !== undefined && cursor !== "") params.set("after", String(cursor));
        if (this.types.length) params.set("types", this.types.join(","));
        const path = "/api/events/stream" + (params.size ? `?${params}` : "");

        if (this.outageAt === null) this.outageAt = Date.now();
        this.cutoffMs = this.catchUpMs === null ? null : this.outageAt - this.catchUpMs;
        this.skipped = 0;
        this.abort = new AbortController();
        let idleTimer = null;
        const armIdle = () => {
            clearTimeout(idleTimer);
            idleTimer = setTimeout(() => this.abort.abort(), IDLE_MS);
            if (idleTimer.unref) idleTimer.unref();
        };
        try {
            armIdle();
            const resp = await fetch(this.client.baseUrl + path, {
                headers: this.client.headers({ Accept: "text/event-stream" }),
                signal: this.abort.signal,
            });
            if (!resp.ok) {
                throw new Error(`stream HTTP ${resp.status}`);
            }
            // A good connection ends the backoff: the next drop retries
            // after one second, not after the last outage's delay.
            this.backoffMs = INITIAL_BACKOFF_MS;
            this.onStatus("connected");

            const decoder = new TextDecoder();
            let buffer = "";
            armIdle();
            // SSE frames end at a blank line; the server (sse-starlette)
            // writes \r\n line endings, so match either.
            const frameEnd = /\r?\n\r?\n/;
            for await (const chunk of resp.body) {
                if (this.stopped) return;
                // The watchdog is for a silent connection, not for slow
                // handlers: it is off while this chunk's events are handled.
                clearTimeout(idleTimer);
                buffer += decoder.decode(chunk, { stream: true });
                let match;
                while ((match = frameEnd.exec(buffer)) !== null) {
                    if (this.stopped) return;
                    const frame = buffer.slice(0, match.index);
                    buffer = buffer.slice(match.index + match[0].length);
                    await this._handleFrame(frame);
                }
                armIdle();
            }
            throw new Error("stream ended");
        } finally {
            clearTimeout(idleTimer);
            this._reportSkipped();
        }
    }

    async _handleFrame(frame) {
        let id = null;
        let event = "message";
        const dataLines = [];
        for (const line of frame.split(/\r?\n/)) {
            if (line.startsWith("id:")) id = line.slice(3).trim();
            else if (line.startsWith("event:")) event = line.slice(6).trim();
            else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
        }
        if (event === "ping") return;
        // A comment-only frame (the server's ": ping" keepalive) carries no
        // field at all: it keeps the idle watchdog fed and nothing more.
        if (id === null && event === "message" && dataLines.length === 0) return;
        let data = dataLines.join("\n");
        try {
            data = JSON.parse(data);
        } catch {
            // leave as text
        }
        if (event === "stream.reset") {
            // A cursor ahead of the newest event (after a database restore)
            // would stay ahead until ids caught up: move it back now.
            const newest = data && typeof data === "object" ? Number(data.newest) : NaN;
            const asked = data && typeof data === "object" ? Number(data.requested_after) : NaN;
            if (Number.isInteger(newest) && newest >= 0 && asked > newest) {
                this.cursor = newest;
                this.handled.clear();
                await this.saveCursor(String(newest));
            }
            this.onReset();
            return;
        }
        if (event === "stream.position") {
            // An idle stream has nothing left to replay: the outage is over.
            this.outageAt = null;
            const position = data && typeof data === "object" ? Number(data.id) : NaN;
            if (Number.isInteger(position) && position >= 0) await this._advance(position);
            return;
        }
        const dataId = data && typeof data === "object" && Number.isInteger(data.id) ? data.id : null;
        const eventId = id !== null ? id : dataId !== null ? String(dataId) : null;
        if (dataId !== null && this.handled.has(dataId)) {
            // Replayed after a reconnect: already handled.
            if (id) await this._advance(Number(id));
            return;
        }
        const occurred = occurredAtMs(data);
        if (occurred !== null && Date.now() - occurred < LIVE_MS) this.outageAt = null;
        if (this.cutoffMs !== null && occurred !== null && occurred < this.cutoffMs) {
            this.skipped += 1;
        } else {
            // The first event inside the window ends the catch-up.
            this._reportSkipped();
            try {
                await this.onEvent({ id: eventId, event, data });
            } catch (err) {
                if (this.stopped) return;
                if (isTransient(err) && this._mayRetry(eventId)) {
                    throw new RetryEvent(`event ${eventId || "(no id)"}: ${String(err.message || err).slice(0, 80)}`);
                }
                this.onError(err, { id: eventId, event, data });
            }
        }
        // A consumer stopped while its handler ran saves nothing: the event
        // is handled again when the flow next starts.
        if (this.stopped) return;
        if (id) await this._advance(Number(id));
        else if (dataId !== null) this.handled.add(dataId);
    }

    // Counts handling attempts of one event; false once it has had enough.
    _mayRetry(eventId) {
        if (this.retries.id !== eventId) this.retries = { id: eventId, count: 0 };
        this.retries.count += 1;
        return this.retries.count <= RETRY_LIMIT;
    }

    // Move the cursor forward to ``position``; never back.
    async _advance(position) {
        if (!Number.isFinite(position)) return;
        if (this.cursor !== null && position <= this.cursor) return;
        this.cursor = position;
        for (const handledId of this.handled) if (handledId <= position) this.handled.delete(handledId);
        await this.saveCursor(String(position));
    }

    _reportSkipped() {
        if (!this.skipped) return;
        const count = this.skipped;
        this.skipped = 0;
        this.onSkipped(count);
    }
}

module.exports = { StreamConsumer, isTransient };
