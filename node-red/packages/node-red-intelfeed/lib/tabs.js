/**
 * What the runtime tells IntelFeed about its tabs: id, label, disabled and
 * a hash of each tab's contents.
 *
 * A deploy from the editor saves every tab, and Node-RED's audit event
 * names only the user. IntelFeed compares each tab's hash with the one it
 * stored, so only the tabs the deploy changed get that user as owner.
 */

"use strict";

const crypto = require("node:crypto");

// JSON with object keys in a fixed order, so the same node always hashes
// the same whatever order the editor wrote its properties in.
function canonical(value) {
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (value && typeof value === "object") {
        return `{${Object.keys(value)
            .sort()
            .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
            .join(",")}}`;
    }
    return JSON.stringify(value === undefined ? null : value);
}

/**
 * The tabs in ``flows`` (the body of GET /flows: a flat list of nodes, or
 * an object holding one), each with its content hash. The hash covers the
 * tab node and every node on it.
 */
function tabReports(flows) {
    const nodes = Array.isArray(flows) ? flows : (flows && flows.flows) || [];
    const onTab = new Map();
    for (const node of nodes) {
        if (!node || !node.z) continue;
        if (!onTab.has(node.z)) onTab.set(node.z, []);
        onTab.get(node.z).push(node);
    }
    return nodes
        .filter((n) => n && n.type === "tab")
        .map((tab) => {
            const members = (onTab.get(tab.id) || []).slice().sort((a, b) => String(a.id).localeCompare(String(b.id)));
            const hash = crypto.createHash("sha256").update(canonical([tab, members])).digest("hex");
            return { tab_id: tab.id, label: tab.label || "", disabled: !!tab.disabled, content_hash: hash };
        });
}

module.exports = { tabReports, canonical };
