/**
 * The resumable stream consumer behind the intelfeed in node.
 * Connects to GET /api/events/stream, parses SSE, keeps the cursor via the
 * caller's load/save hooks (the node uses the file context store), and
 * reconnects with backoff. stream.reset calls onReset and clears the
 * cursor so the consumer starts from now instead of replaying forever.
 */

"use strict";

class StreamConsumer {
    constructor({ client, types, loadCursor, saveCursor, onEvent, onStatus, onReset }) {
        this.client = client;
        this.types = types || [];
        this.loadCursor = loadCursor;
        this.saveCursor = saveCursor;
        this.onEvent = onEvent;
        this.onStatus = onStatus || (() => {});
        this.onReset = onReset || (() => {});
        this.stopped = false;
        this.backoffMs = 1000;
        this.abort = null;
    }

    stop() {
        this.stopped = true;
        if (this.abort) this.abort.abort();
    }

    async run() {
        while (!this.stopped) {
            try {
                await this._connectOnce();
                this.backoffMs = 1000;
            } catch (err) {
                if (this.stopped) return;
                this.onStatus("disconnected: " + String(err.message || err).slice(0, 60));
                await new Promise((r) => setTimeout(r, this.backoffMs));
                this.backoffMs = Math.min(this.backoffMs * 2, 60000);
            }
        }
    }

    async _connectOnce() {
        const cursor = await this.loadCursor();
        const params = new URLSearchParams();
        if (cursor !== null && cursor !== undefined && cursor !== "") params.set("after", String(cursor));
        if (this.types.length) params.set("types", this.types.join(","));
        const path = "/api/events/stream" + (params.size ? `?${params}` : "");

        this.abort = new AbortController();
        const resp = await fetch(this.client.baseUrl + path, {
            headers: this.client.headers({ Accept: "text/event-stream" }),
            signal: this.abort.signal,
        });
        if (!resp.ok) {
            throw new Error(`stream HTTP ${resp.status}`);
        }
        this.onStatus("connected");

        const decoder = new TextDecoder();
        let buffer = "";
        for await (const chunk of resp.body) {
            if (this.stopped) return;
            buffer += decoder.decode(chunk, { stream: true });
            let index;
            while ((index = buffer.indexOf("\n\n")) >= 0) {
                const frame = buffer.slice(0, index);
                buffer = buffer.slice(index + 2);
                await this._handleFrame(frame);
            }
        }
        throw new Error("stream ended");
    }

    async _handleFrame(frame) {
        let id = null;
        let event = "message";
        const dataLines = [];
        for (const line of frame.split("\n")) {
            if (line.startsWith("id:")) id = line.slice(3).trim();
            else if (line.startsWith("event:")) event = line.slice(6).trim();
            else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
        }
        if (event === "ping") return;
        if (event === "stream.reset") {
            await this.saveCursor(null);
            this.onReset();
            return;
        }
        let data = dataLines.join("\n");
        try {
            data = JSON.parse(data);
        } catch {
            // leave as text
        }
        await this.onEvent({ id, event, data });
        if (id) await this.saveCursor(id);
    }
}

module.exports = { StreamConsumer };
