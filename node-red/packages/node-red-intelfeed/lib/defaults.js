/**
 * What a node field is when a flow does not set it. The editor form
 * (nodes/intelfeed.html) starts new nodes with the same values, and
 * test/nodes.test.js checks the two agree, so a flow built over the admin
 * API behaves like one built by hand.
 */

"use strict";

const DEFAULTS = {
    "intelfeed-in": {
        types: "entry.pipeline_completed",
        keywordIsRegex: true,
        attachFacts: true,
        catchUpMinutes: 60,
    },
    "intelfeed-webhook-in": { catchUpMinutes: 60 },
    "intelfeed-event-sample": { count: 1, attachFacts: true },
    "intelfeed-entries": { sinceHours: 24, limit: 50, sort: "newest" },
    "intelfeed-entry": { action: "tag" },
    "intelfeed-extract": { kind: "ttps" },
    "intelfeed-ai": { foldThreads: true, timeoutSeconds: 300 },
    "intelfeed-collect": { action: "threat_board", template: "manual" },
    "intelfeed-format": { platform: "slack", username: "IntelFeed" },
    "intelfeed-webhook": { oncePer: "event" },
    "intelfeed-email": { bodyFormat: "markdown" },
    "intelfeed-file": { filename: "flow-output.txt", visibility: "owner" },
    "intelfeed-link": { action: "create", target: "file", listScope: "all" },
    "intelfeed-api": { method: "GET" },
    "intelfeed-python": { code: "return msg", timeoutSeconds: 30 },
};

/** The node's config with every unset field filled from DEFAULTS. */
function withDefaults(type, config) {
    const out = { ...config };
    for (const [key, value] of Object.entries(DEFAULTS[type] || {})) {
        if (out[key] === undefined || out[key] === null) out[key] = value;
    }
    return out;
}

module.exports = { DEFAULTS, withDefaults };
