/**
 * One HTTP client for every IntelFeed node. The base URL comes from the
 * config node (default: the INTELFEED_API_URL env), the token only ever
 * from INTELFEED_TOKEN — it is the container's one credential and is
 * never stored in a flow. Every request carries the flow and node ids,
 * which the API writes to automation_activity.
 */

"use strict";

const AUTH_DENYLIST = [/^\/api\/auth\//, /^\/api\/tokens(\/|$)/, /^\/api\/automation\/editor\//];

function refusedPath(path) {
    const clean = String(path || "").split("?")[0];
    return AUTH_DENYLIST.some((re) => re.test(clean));
}

class IntelFeedClient {
    constructor({ baseUrl, token, flowId, nodeId }) {
        this.baseUrl = (baseUrl || process.env.INTELFEED_API_URL || "http://frontend").replace(/\/$/, "");
        this.token = token || process.env.INTELFEED_TOKEN || "";
        this.flowId = flowId || "";
        this.nodeId = nodeId || "";
    }

    headers(extra) {
        const h = {
            Authorization: `Bearer ${this.token}`,
            "Content-Type": "application/json",
            ...extra,
        };
        if (this.flowId) h["X-IntelFeed-Flow"] = this.flowId;
        if (this.nodeId) h["X-IntelFeed-Node"] = this.nodeId;
        return h;
    }

    async request(method, path, { json, headers, timeoutMs = 30000, raw = false } = {}) {
        if (refusedPath(path)) {
            throw new Error(`Refused: flows may not call ${path} (credential routes)`);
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
            const detail =
                (body && body.error && (body.error.message || body.error)) || (body && body.detail) || resp.status;
            const err = new Error(`IntelFeed ${method} ${path} failed: ${JSON.stringify(detail).slice(0, 300)}`);
            err.statusCode = resp.status;
            err.body = body;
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

module.exports = { IntelFeedClient, refusedPath };
