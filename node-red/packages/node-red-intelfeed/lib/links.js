/**
 * The link node's requests: config and message in, one REST call out.
 * Kept apart from the node so the rules (which id wins, what is left
 * out) are testable without Node-RED.
 *
 * Actions:
 *   create      POST   /api/automation/links
 *   list        GET    /api/automation/links[?file_id=…&include_inactive=true]
 *   revoke      DELETE /api/automation/links/{id}
 *   revoke-all  POST   /api/automation/links/revoke-all   (admin token only)
 */

"use strict";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function trimmed(value) {
    return value === undefined || value === null ? "" : String(value).trim();
}

function uuidOrThrow(value, what) {
    const v = trimmed(value);
    if (!UUID_RE.test(v)) throw new Error(`${what}: "${v}" is not an id`);
    return v;
}

function cidrList(value) {
    if (Array.isArray(value)) return value.map(trimmed).filter(Boolean);
    return trimmed(value)
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
}

/**
 * @param {object} config  the node's saved form
 * @param {object} msg     the incoming message
 * @param {object} [slot]  { flowId, nodeId } of the file node a slot link serves
 * @returns {{ method: string, path: string, json?: object }}
 */
function buildLinkRequest(config, msg, slot) {
    const action = config.action || "create";
    msg = msg || {};

    if (action === "list") {
        const qs = new URLSearchParams();
        const fileId = trimmed(msg.file_id) || trimmed(config.fileId);
        if (config.listScope === "file") qs.set("file_id", uuidOrThrow(fileId, "File id"));
        if (config.includeInactive) qs.set("include_inactive", "true");
        const q = qs.toString();
        return { method: "GET", path: "/api/automation/links" + (q ? `?${q}` : "") };
    }

    if (action === "revoke") {
        const linkId = trimmed(msg.link_id) || trimmed(config.linkId);
        return { method: "DELETE", path: `/api/automation/links/${uuidOrThrow(linkId, "Link id")}` };
    }

    if (action === "revoke-all") {
        return { method: "POST", path: "/api/automation/links/revoke-all" };
    }

    if (action !== "create") throw new Error(`Unknown action "${action}"`);

    const json = {};
    if (config.target === "slot") {
        if (!slot || !slot.flowId || !slot.nodeId) throw new Error("Pick the file node the link serves");
        json.flow_id = slot.flowId;
        json.node_id = slot.nodeId;
    } else {
        json.file_id = uuidOrThrow(trimmed(msg.file_id) || trimmed(config.fileId), "File id");
    }

    const days = msg.expires_in_days !== undefined ? msg.expires_in_days : config.days;
    if (trimmed(days) !== "") {
        const n = Number(days);
        if (!Number.isInteger(n) || n < 0) throw new Error(`Days: "${days}" is not a whole number`);
        json.expires_in_days = n;
    }
    const maxDl = trimmed(config.maxDownloads);
    if (maxDl !== "") {
        const n = Number(maxDl);
        if (!Number.isInteger(n) || n < 1) throw new Error(`Max downloads: "${maxDl}" is not a whole number`);
        json.max_downloads = n;
    }
    const cidrs = cidrList(msg.allowed_cidrs !== undefined ? msg.allowed_cidrs : config.allowedCidrs);
    if (cidrs.length) json.allowed_cidrs = cidrs;

    return { method: "POST", path: "/api/automation/links", json };
}

module.exports = { buildLinkRequest, cidrList };
