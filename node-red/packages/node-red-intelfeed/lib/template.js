"use strict";

const PLACEHOLDER = /\{\{\s*([\w.$]+)\s*\}\}/g;
const WHOLE = /^\{\{\s*([\w.$]+)\s*\}\}$/;

function lookup(msg, path) {
    let value = msg;
    for (const part of path.split(".")) {
        if (value === null || value === undefined) return undefined;
        value = value[part];
    }
    return value;
}

/**
 * Fill each {{a.b.c}} with that path's value from the message. Nothing
 * else is evaluated. Missing paths render empty.
 * ``encode`` is applied to each value put in (encodeURIComponent for a URL
 * path, so a value cannot add a path segment or a query string).
 */
function render(template, msg, encode) {
    return String(template || "").replace(PLACEHOLDER, (_m, path) => {
        const value = lookup(msg, path);
        if (value === null || value === undefined) return "";
        return encode ? encode(String(value)) : String(value);
    });
}

/**
 * Parse a JSON template, then fill {{…}} inside its string values. The text
 * is parsed before anything from the message is put in, so a value (an
 * article title, say) cannot add or change keys. A string that is only one
 * placeholder takes the value's own type, so "{{entry_ids}}" becomes the
 * array. A placeholder outside a string is not valid JSON and is refused.
 */
function renderJson(template, msg) {
    let parsed;
    try {
        parsed = JSON.parse(String(template));
    } catch (err) {
        throw new Error(`Not valid JSON (write every {{…}} inside quotes): ${err.message}`);
    }
    const fill = (value) => {
        if (typeof value === "string") {
            const whole = value.match(WHOLE);
            if (whole) {
                const found = lookup(msg, whole[1]);
                return found === null || found === undefined ? "" : found;
            }
            return render(value, msg);
        }
        if (Array.isArray(value)) return value.map(fill);
        if (value && typeof value === "object") {
            const out = {};
            for (const [key, inner] of Object.entries(value)) out[key] = fill(inner);
            return out;
        }
        return value;
    };
    return fill(parsed);
}

module.exports = { render, renderJson };
