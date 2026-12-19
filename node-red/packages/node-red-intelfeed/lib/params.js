/**
 * The tool node's per-parameter config: each parameter is saved as
 * { t, v } — t is "msg" (a dotted path into the message), "str", "num",
 * "bool" or "json". Resolution happens per message; empty values are
 * left out entirely, so the tool sees only what was actually set.
 */

"use strict";

function getByPath(obj, path) {
    let value = obj;
    for (const part of String(path).split(".")) {
        if (value === null || value === undefined) return undefined;
        value = value[part];
    }
    return value;
}

function resolveParams(params, msg) {
    const out = {};
    for (const [name, spec] of Object.entries(params || {})) {
        if (!spec || typeof spec !== "object") continue;
        const t = spec.t || "str";
        const v = spec.v;
        let value;
        if (t === "msg") {
            value = getByPath(msg, v);
        } else if (t === "num") {
            value = v === "" || v === null || v === undefined ? undefined : Number(v);
            if (Number.isNaN(value)) throw new Error(`Parameter ${name}: "${v}" is not a number`);
        } else if (t === "bool") {
            value = v === true || v === "true";
        } else if (t === "json") {
            if (v === "" || v === null || v === undefined) continue;
            try {
                value = JSON.parse(v);
            } catch {
                throw new Error(`Parameter ${name}: invalid JSON`);
            }
        } else {
            value = v;
        }
        if (value === undefined || value === null || value === "") continue;
        out[name] = value;
    }
    return out;
}

module.exports = { resolveParams, getByPath };
