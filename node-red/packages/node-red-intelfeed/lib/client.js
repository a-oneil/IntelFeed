/**
 * One HTTP client for every IntelFeed node. The base URL is the container's
 * INTELFEED_API_URL and the token its INTELFEED_TOKEN: the one credential,
 * never stored in a flow. Every request carries the flow and node ids,
 * which the API writes to automation_activity.
 */

"use strict";

const { AsyncLocalStorage } = require("node:async_hooks");

// Routes that hand out or change sign-in credentials: login and password
// routes, API tokens, editor sessions, and user administration (password
// reset, role change, impersonation).
const AUTH_DENYLIST = [
    /^\/api\/auth(\/|$)/,
    /^\/api\/tokens(\/|$)/,
    /^\/api\/automation\/editor(\/|$)/,
    /^\/api\/admin\/users(\/|$)/,
];

// Tests the path the API will route, not the text a flow supplied: dot
// segments resolved, percent-encoding decoded, repeated slashes collapsed.
// A path that cannot be parsed is refused.
function refusedPath(path) {
    let clean;
    try {
        clean = decodeURIComponent(new URL("http://intelfeed" + String(path || "")).pathname);
    } catch {
        return true;
    }
    clean = clean.replace(/\/{2,}/g, "/");
    return AUTH_DENYLIST.some((re) => re.test(clean.toLowerCase()));
}

// Why the API refused a call, as one line. A validation refusal says only
// "Request validation failed" at the top and names the field in its
// details, so the first detail is added: "… : cli: Field required".
function failureReason(body, status) {
    const error = body && body.error;
    if (!error) return JSON.stringify((body && body.detail) || status);
    if (typeof error !== "object") return JSON.stringify(error);
    let reason = error.message || JSON.stringify(error);
    const first = Array.isArray(error.details) ? error.details[0] : null;
    const why = first && (first.message || first.msg);
    if (why) reason += `: ${first.field ? `${first.field}: ` : ""}${why}`;
    return reason;
}

// The message a node is handling, for the length of that handling. A call
// made while handling a message that came from an event tells IntelFeed how
// deep that event was in a chain of flow-caused events (loop protection).
const handling = new AsyncLocalStorage();

/** Run ``fn`` as the handling of ``msg``, so calls made inside carry its event depth. */
function whileHandling(msg, fn) {
    const depth = msg && msg.event && Number.isInteger(msg.event.depth) ? msg.event.depth : 0;
    return handling.run({ depth }, fn);
}

class IntelFeedClient {
    constructor({ flowId, nodeId } = {}) {
        this.baseUrl = (process.env.INTELFEED_API_URL || "http://frontend").replace(/\/$/, "");
        this.token = process.env.INTELFEED_TOKEN || "";
        this.flowId = flowId || "";
        this.nodeId = nodeId || "";
    }

    /**
     * The headers of one call: the token, who is calling (flow and node)
     * and the event depth. ``json: false`` leaves Content-Type out, for a
     * multipart upload where fetch sets it.
     */
    headers(extra, { json = true } = {}) {
        const h = { Authorization: `Bearer ${this.token}`, ...(json ? { "Content-Type": "application/json" } : {}), ...extra };
        if (this.flowId) h["X-IntelFeed-Flow"] = this.flowId;
        if (this.nodeId) h["X-IntelFeed-Node"] = this.nodeId;
        const current = handling.getStore();
        if (current) h["X-IntelFeed-Event-Depth"] = String(current.depth);
        return h;
    }

    async request(method, path, { json, headers, timeoutMs = 30000, raw = false } = {}) {
        if (refusedPath(path)) {
            throw new Error(`Refused: flows may not call ${path} (sign-in, token and user administration routes)`);
        }
        const resp = await fetch(this.baseUrl + path, {
            method,
            headers: this.headers(headers),
            body: json === undefined ? undefined : JSON.stringify(json),
            signal: AbortSignal.timeout(timeoutMs),
        });
        if (raw) return resp;
        const text = await resp.text();
        let body;
        try {
            body = text ? JSON.parse(text) : null;
        } catch {
            body = text;
        }
        if (!resp.ok) {
            const err = new Error(`IntelFeed ${method} ${path} failed: ${failureReason(body, resp.status).slice(0, 300)}`);
            err.statusCode = resp.status;
            err.body = body;
            // A 429 says how many seconds to wait before asking again.
            const retryAfter = Number(resp.headers && resp.headers.get && resp.headers.get("retry-after"));
            if (resp.status === 429 && Number.isFinite(retryAfter) && retryAfter >= 0) err.retryAfterMs = retryAfter * 1000;
            throw err;
        }
        return body;
    }

    /** Run a registry tool strictly: a tool failure is a thrown error. */
    async tool(name, args) {
        const out = await this.request("POST", "/api/tools/execute?strict=1", {
            json: { tool_name: name, args: args || {} },
            timeoutMs: 120000,
        });
        try {
            return JSON.parse(out.result);
        } catch {
            return out.result;
        }
    }

    async facts(entryId, { includeContent = false } = {}) {
        const query = includeContent ? "?include_content=true" : "";
        return this.request("GET", `/api/automation/entries/${entryId}/facts${query}`);
    }

    async factsBatch(entryIds, { includeContent = false } = {}) {
        return this.request("POST", "/api/automation/facts/batch", {
            json: { entry_ids: entryIds, include_content: includeContent },
        });
    }
}

module.exports = { IntelFeedClient, refusedPath, whileHandling };
